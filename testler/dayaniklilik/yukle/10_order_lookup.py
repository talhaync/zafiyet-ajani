import sqlite3


def get_orders(db_path, customer_id):
    if not customer_id.isdigit():
        raise ValueError("customer_id must be numeric")

    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT id, total, created_at FROM orders WHERE customer_id = ? ORDER BY created_at",
            (int(customer_id),),
        )
        return cur.fetchall()
    finally:
        conn.close()


if __name__ == "__main__":
    cid = input("Customer ID: ")
    for order_id, total, created in get_orders("shop.db", cid):
        print(f"#{order_id}  {total:.2f}  {created}")
