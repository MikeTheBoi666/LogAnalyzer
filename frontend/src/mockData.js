export const MOCK_LOGS = [
  {
    id: 1,
    timestamp: '2026-11-21T10:30:15Z',
    src_ip: '192.168.1.10',
    dst_ip: '8.8.8.8',
    dst_port: 443,
    protocol: 'tcp',
    duration: 1.25,
    bytes_sent: 1024,
    bytes_received: 4096
  },
  {
    id: 2,
    timestamp: '2026-11-21T10:31:02Z',
    src_ip: '192.168.1.10',
    dst_ip: '185.220.101.4',
    dst_port: 8080,
    protocol: 'tcp',
    duration: 0.45,
    bytes_sent: 512,
    bytes_received: 128
  }
]

export const MOCK_ALERTS = [
  {
    id: 101,
    finestra: '10:30:00 – 10:31:00',
    tipo: 'Regola comportamentale (Mock)',
    ip: '185.220.101.4',
    motivo: 'Contattate più porte sospette nello stesso intervallo di 60 secondi'
  }
]

export const MOCK_HISTORY_LOGS = [
  {
    id: 99,
    timestamp: '2026-11-20T16:12:00Z',
    src_ip: '192.168.1.10',
    dst_ip: '1.1.1.1',
    dst_port: 53,
    protocol: 'udp',
    duration: 0.03,
    bytes_sent: 64,
    bytes_received: 128
  }
]