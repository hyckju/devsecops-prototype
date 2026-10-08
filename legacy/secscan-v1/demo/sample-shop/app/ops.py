import os
import subprocess


def ping(host):
    # 취약: 셸 명령에 사용자 입력 연결 (CWE-78)
    os.system("ping -c 1 " + host)


def archive(path):
    subprocess.run(f"tar czf backup.tgz {path}", shell=True, check=True)


def archive_safe(path):
    subprocess.run(["tar", "czf", "backup.tgz", path], check=True)
