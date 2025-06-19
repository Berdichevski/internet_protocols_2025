import socket
import struct
import time
import argparse


def sntp_client(server_ip, server_port=123):
    request = struct.pack("!BBBbII4s4s4s", 0x1C, 0, 0, 0, 0, 0,
                          b'\x00\x00\x00\x00', b'\x00\x00\x00\x00', b'\x00\x00\x00\x00')

    client_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client_socket.settimeout(2)

    client_socket.sendto(request, (server_ip, server_port))

    try:
        data, _ = client_socket.recvfrom(1024)
    except socket.timeout:
        print("Не удалось получить ответ от сервера.")
        client_socket.close()
        return

    unpacked_data = struct.unpack("!BBBbII4s4s4s", data)

    server_time = unpacked_data[4]

    server_time = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(server_time))

    print(server_time)
    client_socket.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument('server_ip')
    parser.add_argument('-p', '--port', type=int, default=123)

    args = parser.parse_args()

    sntp_client(args.server_ip, args.port)
