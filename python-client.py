import base64
import socket

server_ip = input("Введите IP-adress: ")
server_port = int(input("Введите порт: "))

message = input("Введите сообщение: ")
message_bytes = message.encode('utf-8')
base64_bytes = base64.b64encode(message_bytes)
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect((server_ip, server_port))
sock.send(base64_bytes)

response = sock.recv(1024)

response_message = base64.b64decode(response).decode('utf-8')

print(f"Ответ от сервера: {response_message}")
sock.close()
