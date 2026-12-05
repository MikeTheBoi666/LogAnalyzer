"""Convert original IoT-23 conn.log.labeled into Zeek JSON Lines + labels.

No dependency on the application or on external packages. No model changes.
Run from the repository root with python -m backend.validation.convert_iot23.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
from pathlib import Path


REQUIRED = {'ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h',
            'id.resp_p', 'proto', 'label', 'detailed-label'}

# IoT-23 exports may use different names for the same label column.
FIELD_ALIASES = {'det_label': 'detailed-label',
                 'detailed_label': 'detailed-label',
                 'detailedlabel': 'detailed-label',
                 'detailed-label': 'detailed-label'}

def normalize_field(name):
    return FIELD_ALIASES.get(name.casefold(), name)


def typed_value(value, zeek_type):
    """Represent missing Zeek values as absent JSON fields (None internally)."""
    if value == '-':
        return None
    if value == '(empty)':
        return [] if zeek_type.startswith(('set[', 'vector[')) else ''
    if zeek_type in ('time', 'interval', 'double'):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError('Non-finite numeric field')
        return number
    if zeek_type in ('count', 'port', 'int'):
        number = int(value)
        if zeek_type == 'count' and number < 0:
            raise ValueError('Negative count')
        if zeek_type == 'port' and not 0 <= number <= 65535:
            raise ValueError('Invalid port')
        return number
    if zeek_type == 'bool':
        if value not in ('T', 'F'):
            raise ValueError('Invalid boolean')
        return value == 'T'
    if zeek_type == 'addr':
        ipaddress.ip_address(value)
    if zeek_type.startswith(('set[', 'vector[')):
        subtype = zeek_type.split('[', 1)[1][:-1]
        return [typed_value(item, subtype) for item in value.split(',')]
    return value


def convert(input_path, output_dir):
    """Strictly convert all rows; preserve labels outside the detector input.

    IoT-23 original logs mix tabs and runs of spaces at the label suffix.
    Use whitespace splitting with a limit so a multi-word detailed label
    remains a single value. Unexpected schemas/rows fail rather than silently
    losing ground truth. The source and existing outputs are never overwritten.
    """
    input_path, output_dir = Path(input_path), Path(output_dir)
    targets = [output_dir / name for name in
               ('conn.log', 'flow_labels.json', 'dataset_report.json')]
    if not input_path.is_file():
        raise FileNotFoundError(input_path)
    if any(p.exists() or p.resolve() == input_path.resolve() for p in targets):
        raise FileExistsError('Output already exists; choose a fresh output directory')
    fields = types = None
    records, labels = [], []
    counts, detailed = Counter(), Counter()
    sources, destinations = Counter(), Counter()
    with input_path.open(encoding='utf-8-sig') as source:
        for lineno, line in enumerate(source, 1):
            line = line.strip()
            if not line:
                continue
            if line.startswith('#fields'):
                raw_fields = line.split()[1:]
                new_fields = [normalize_field(name) for name in raw_fields]
                missing = sorted(REQUIRED.difference(new_fields))
                if (missing or
                        new_fields[-2:] != ['label', 'detailed-label'] or
                        len(new_fields) != len(set(new_fields))):
                    raise ValueError(
                        f'Unsupported #fields at line {lineno}; '
                        f'missing={missing}; columns={raw_fields!r}; '
                        'expected unique columns ending in label and detailed-label '
                        '(or det_label/detailed_label)'
                    )
                if fields is not None and new_fields != fields:
                    raise ValueError(f'Changed #fields at line {lineno}')
                fields = new_fields
            elif line.startswith('#types'):
                new_types = line.split()[1:]
                if fields is None or len(new_types) != len(fields):
                    raise ValueError(f'Invalid #types at line {lineno}')
                if types is not None and types != new_types:
                    raise ValueError(f'Changed #types at line {lineno}')
                types = new_types
            elif line.startswith('#'):
                continue
            else:
                if fields is None or types is None:
                    raise ValueError(f'Missing Zeek header before line {lineno}')
                parts = line.split(maxsplit=len(fields)-1)
                if len(parts) != len(fields):
                    raise ValueError(f'Incorrect column count at line {lineno}')
                row = dict(zip(fields, parts))
                # Preserve raw labels verbatim, but use an explicit binary class.
                raw_label = row['label']
                label = {'benign': 'benign', 'malicious': 'malicious'}.get(
                    raw_label.casefold(), 'unknown')
                try:
                    event = {}
                    for key, kind in zip(fields[:-2], types[:-2]):
                        value = typed_value(row[key], kind)
                        if value is not None:
                            event[key] = value
                    for key in ('ts', 'uid', 'id.orig_h', 'id.resp_h', 'proto'):
                        if key not in event or event[key] == '':
                            raise ValueError(f'Missing required value: {key}')
                    datetime.fromtimestamp(event['ts'], timezone.utc)
                except (ValueError, OverflowError, OSError, TypeError) as exc:
                    raise ValueError(f'Invalid record at line {lineno}: {exc}') from exc
                records.append(event)
                labels.append({'output_line': len(records), 'source_line': lineno,
                               'uid': event['uid'], 'ts': event['ts'],
                               'src_ip': event['id.orig_h'], 'dst_ip': event['id.resp_h'],
                               'label': label, 'original_label': raw_label,
                               'detailed-label': row['detailed-label']})
                counts[label] += 1
                detailed[row['detailed-label']] += 1
                sources[event['id.orig_h']] += 1
                destinations[event['id.resp_h']] += 1
    if not records:
        raise ValueError('No connection records found')
    timestamps = [r['ts'] for r in records]
    report = {'source': str(input_path),
              'source_sha256': hashlib.sha256(input_path.read_bytes()).hexdigest(),
              'converted_records': len(records), 'label_counts': dict(counts),
              'detailed_label_counts': dict(detailed),
              'first_event_utc': datetime.fromtimestamp(min(timestamps), timezone.utc).isoformat(),
              'last_event_utc': datetime.fromtimestamp(max(timestamps), timezone.utc).isoformat(),
              'top_sources': sources.most_common(10),
              'top_destinations': destinations.most_common(10)}
    output_dir.mkdir(parents=True, exist_ok=True)
    with targets[0].open('x', encoding='utf-8', newline='\n') as out:
        for record in records:
            out.write(json.dumps(record, ensure_ascii=False, allow_nan=False) + '\n')
    for path, data in zip(targets[1:], (labels, report)):
        with path.open('x', encoding='utf-8', newline='\n') as out:
            json.dump(data, out, indent=2, ensure_ascii=False, allow_nan=False)
            out.write('\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args()
    try:
        report = convert(args.input, args.output_dir)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print('Saved:', Path(args.output_dir))


if __name__ == '__main__':
    main()
