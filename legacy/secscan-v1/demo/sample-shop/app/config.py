import os

# 취약: 자격증명 하드코딩 (CWE-798) — 시연용 가짜 값
DB_PASSWORD = "Shop-Adm1n-2026!"
PAYMENT_API_KEY = "pk_demo_4f9a2c7e1b3d5a60"

# 안전: 환경변수에서 주입
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD")
