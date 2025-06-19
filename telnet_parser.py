import socket
import re


def query_ripe_whois(target):
    host = "whois.iana.org"
    port = 43

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((host, port))
            s.sendall(target.encode("utf-8") + b"\n")
            response = s.recv(4096).decode("utf-8", errors="ignore")
            return parse_whois_response(response)
    except Exception as e:
        return f"Ошибка: {e}"


def parse_whois_response(response):
    # делим лишние пробелы
    cleaned_response = re.sub(r"\s+", " ", response).strip()

    # запихиваем все подходящие пары ключ-значение
    matches = re.findall(r"(\S+):\s*(.+?)\s*(?=\S+:|$)", cleaned_response)

    # форматируем вывод с цветом и жирным шрифтом
    parsed_data = "\n".join([f"\033[1m{key}\033[0m: \033[32m{value}\033[0m" for key, value in matches])
    return parsed_data if parsed_data else "Не удалось распознать ответ."


if __name__ == "__main__":
    target = input("Введите IP-адрес или доменное имя: ")
    result = query_ripe_whois(target)
    print("\nРезультат запроса:\n")
    print(result)
