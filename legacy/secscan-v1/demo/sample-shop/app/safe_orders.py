import sqlite3


def find_order(conn: sqlite3.Connection, order_id: str):
    # 안전: 파라미터 바인딩
    cur = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
    return cur.fetchone()
