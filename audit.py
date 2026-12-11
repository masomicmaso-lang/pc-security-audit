import socket
import hashlib
import os
import platform
from datetime import datetime

PORTS_TO_CHECK = {
    21: "FTP (передача файлов без шифрования)",
    22: "SSH (удаленный доступ)",
    23: "Telnet (небезопасный удаленный доступ)",
    80: "HTTP (веб-сервер)",
    443: "HTTPS (защищенный веб-сервер)",
    3389: "RDP (удаленный рабочий стол Windows)"
}

def check_open_ports(target="127.0.0.1"):
    open_ports = []
    for port, desc in PORTS_TO_CHECK.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.3)
        result = sock.connect_ex((target, port))
        if result == 0:
            open_ports.append((port, desc))
        sock.close()
    return open_ports

def get_file_hash(filepath):
    if not os.path.exists(filepath):
        return None
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

def check_password_strength(password):
    issues = []
    if len(password) < 10:
        issues.append("длина меньше 10 символов")
    if not any(c.isdigit() for c in password):
        issues.append("нет цифр")
    if not any(c.isupper() for c in password):
        issues.append("нет заглавных букв")
    if not any(c in "!@#$%^&*()-_=+" for c in password):
        issues.append("нет спецсимволов")
    return issues

def run_audit():
    report_lines = []
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    header = f"=== Отчет аудита безопасности ({now}) ===\nСистема: {platform.system()} {platform.release()}\n"
    print(header)
    report_lines.append(header)

    print("[1/3] Проверка локальных портов...")
    open_ports = check_open_ports()
    if open_ports:
        report_lines.append("Найдены открытые порты:")
        for port, desc in open_ports:
            line = f"  - Порт {port}: {desc}"
            print(line)
            report_lines.append(line)
    else:
        msg = "  Открытых критических портов не обнаружено."
        print(msg)
        report_lines.append(msg)

    print("\n[2/3] Проверка контрольной суммы критических файлов...")
    current_file = __file__
    file_hash = get_file_hash(current_file)
    hash_msg = f"  Файл '{os.path.basename(current_file)}' -> SHA-256: {file_hash[:16]}..."
    print(hash_msg)
    report_lines.append("\nКонтроль целостности:\n" + hash_msg)

    print("\n[3/3] Проверка тестового пароля...")
    sample_pass = "qwerty123"
    pass_issues = check_password_strength(sample_pass)
    if pass_issues:
        pass_msg = f"  Пароль '{sample_pass}' ненадежный: {', '.join(pass_issues)}."
    else:
        pass_msg = f"  Пароль '{sample_pass}' соответствует требованиям."
    print(pass_msg)
    report_lines.append("\nАудит паролей:\n" + pass_msg)

    with open("security_report.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(report_lines))
    print("\nГотово! Полный отчет сохранен в файл security_report.txt")

if __name__ == "__main__":
    run_audit()
