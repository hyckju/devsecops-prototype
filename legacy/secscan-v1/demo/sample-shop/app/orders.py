import sqlite3


def find_order(conn: sqlite3.Connection, order_id: str):
    cur = conn.cursor()
    # 취약: 사용자 입력을 f-string으로 SQL에 삽입 (CWE-89)
    cur.execute(f"SELECT * FROM orders WHERE id = '{order_id}'")
    return cur.fetchone()


def search_orders(conn, keyword):
    query = "SELECT * FROM orders WHERE memo LIKE '%" + keyword + "%'"
    return conn.execute(query).fetchall()
