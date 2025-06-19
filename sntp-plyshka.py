import socket
import struct
import time

SERVER = "ntp0.ntp-servers.net"
PORT = 123
TIME_1970 = 2208988800  # Время 1 января 1970 года в секундах


def get_ntp_time():
    # IPv4, UDP
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    msg = b'\x1b' + 47 * b'\0'  # Запрос с заголовком ntp клиента
    client.sendto(msg, (SERVER, PORT))

    data, _ = client.recvfrom(1024)
    unpacked_data = struct.unpack("!12I", data)

    # Время в секундах с начала эпохи + по ЕКБ
    timestamp = unpacked_data[10] - TIME_1970 + 5 * 60 * 60
    readable_time = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(timestamp))

    return readable_time

print(get_ntp_time())
