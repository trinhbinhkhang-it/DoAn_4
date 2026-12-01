import socket, datetime, pathlib

out = pathlib.Path(r"D:\Lab\data\raw\collected")
out.mkdir(parents=True, exist_ok=True)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 514))
print("Listening on UDP 514...")
while True:
    data, addr = sock.recvfrom(65535)
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with open(out / f"{addr[0]}.log", "ab") as f:
        f.write(f"{ts} ".encode() + data.rstrip(b"\n") + b"\n")