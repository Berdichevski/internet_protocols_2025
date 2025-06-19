import argparse
import socket
import struct
from concurrent.futures import ThreadPoolExecutor

def get_time_from_primary_server(delay):
    ntp_server = "pool.ntp.org"
    port = 123
    buf_size = 48
    TIME1970 = 2208988800
    msg = b'\x1b' + 47 * b'\0'
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(msg, (ntp_server, port))
        data, _ = s.recvfrom(buf_size)
    if len(data) < 48:
        raise ValueError("Invalid NTP response")
    t = struct.unpack("!12I", data)[10]
    t -= TIME1970
    return t + delay + 5*60*60

def handle_request(address, server_socket, delay):
    LI = 0
    VN = 4
    Mode = 4
    Stratum = 2

    timestamp = get_time_from_primary_server(delay)

    response = struct.pack(
        "!BBBbII4s4s4s",
        (LI << 6) | (VN << 3) | Mode,  # LI, VN, Mode
        Stratum,  # Stratum
        0, 0,
        int(timestamp),
        int((timestamp % 1) * 1e9),  # дробная часть времени
        b'\x00\x00\x00\x00', b'\x00\x00\x00\x00', b'\x00\x00\x00\x00'
    )

    server_socket.sendto(response, address)

def start_server(delay, port):
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_socket.bind(('0.0.0.0', port))

    print(f"Сервер времени запущен на порту {port}, с задержкой {delay} секунд")

    with ThreadPoolExecutor(max_workers=10) as executor:
        while True:
            _, address = server_socket.recvfrom(1024)
            print(address[0])
            executor.submit(handle_request, address, server_socket, delay)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument('-d', '--delay', type=int, default=0)
    parser.add_argument('-p', '--port', type=int, default=123)

    args = parser.parse_args()

    start_server(args.delay, args.port)
