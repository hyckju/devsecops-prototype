import os

from flask import request, send_file

BASE_DIR = "/srv/shop/uploads"


def download():
    name = request.args.get("file")
    # 취약: ../ 로 상위 디렉터리 탈출 가능 (CWE-22)
    return send_file(BASE_DIR + "/" + name)


def read_invoice(invoice_name):
    with open("/srv/shop/invoices/" + invoice_name) as fh:
        return fh.read()
