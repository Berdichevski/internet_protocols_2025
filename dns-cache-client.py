#!/usr/bin/env python3
# dns_client.py

import socket
import struct
import random
import argparse

# Функция для построения DNS-запроса
def build_query(name, qtype):
    # Генерируем случайный идентификатор запроса
    query_id = random.randint(0, 0xffff)
    # Флаги: 0x0100 — стандартный рекурсивный запрос
    flags = 0x0100
    qdcount = 1  # одна секция вопроса
    # Заголовок: ID, Flags, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
    header = struct.pack(
        ">HHHHHH", query_id, flags, qdcount, 0, 0, 0
    )

    # Формируем QNAME — доменное имя в формате меток
    qname = b"".join(
        (bytes([len(label)]) + label.encode() for label in name.split('.'))
    ) + b"\x00"

    # Определяем числовой код типа запроса
    qtype_map = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6,
                 "MX": 15, "TXT": 16, "AAAA": 28}
    qtype_val = qtype_map.get(qtype.upper(), 1)
    qclass = 1  # IN (Internet)
    question = qname + struct.pack(
        ">HH", qtype_val, qclass
    )

    return query_id, header + question

# Функция для разбора и вывода ответа
def parse_response(data, query_id):
    # Разбираем заголовок
    resp_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        ">HHHHHH", data[:12]
    )
    if resp_id != query_id:
        print("Получен ответ с неверным ID")
        return

    offset = 12
    # Пропускаем секцию вопроса
    for _ in range(qdcount):
        while data[offset] != 0:
            offset += data[offset] + 1
        offset += 5  # нуль + QTYPE(2) + QCLASS(2)

    # Обрабатываем секцию ответов
    for _ in range(ancount):
        # Проверяем сжатие имени (pointer)
        if data[offset] & 0xC0 == 0xC0:
            offset += 2
        else:
            while data[offset] != 0:
                offset += data[offset] + 1
            offset += 1

        # Читаем поля записи
        rtype, rclass, ttl, rdlength = struct.unpack(
            ">HHIH", data[offset:offset+10]
        )
        offset += 10
        rdata = data[offset:offset+rdlength]
        offset += rdlength

        # Обрабатываем запись типа A
        if rtype == 1 and rdlength == 4:
            ip = ".".join(str(b) for b in rdata)
            print(f"A запись: {ip}")
        else:
            print(f"Запись type={rtype}, длина={rdlength}: {rdata}")

# Основная функция — парсинг аргументов, отправка и получение
def main():
    parser = argparse.ArgumentParser(
        description="DNS клиент для отправки запросов DNS"
    )
    parser.add_argument(
        "-s", "--server", required=True,
        help="IP адрес DNS-сервера"
    )
    parser.add_argument(
        "-p", "--port", type=int, default=53,
        help="Порт DNS-сервера (по умолчанию 53)"
    )
    parser.add_argument(
        "-n", "--name", required=True,
        help="Доменное имя для запроса"
    )
    parser.add_argument(
        "-t", "--type", default="A",
        help="Тип DNS-запроса (A, AAAA, NS, MX, TXT и т.д.)"
    )
    args = parser.parse_args()

    query_id, query = build_query(args.name, args.type)

    # Создаём UDP-сокет
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    try:
        # Отправляем запрос
        sock.sendto(query, (args.server, args.port))
        # Ждём ответа
        data, _ = sock.recvfrom(512)
        parse_response(data, query_id)
    except socket.timeout:
        print("Превышено время ожидания ответа")
    finally:
        sock.close()

if __name__ == "__main__":
    main()
