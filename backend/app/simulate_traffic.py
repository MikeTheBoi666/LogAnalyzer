import socket

TARGET = "frontend"
print(f"Avvio scansione porte su {TARGET}...")

for port in range(80, 105):
    try:
        with socket.create_connection((TARGET, port), timeout=0.05):
            pass
    except OSError:
        pass

print("Scansione completata (25 porte contattate).")