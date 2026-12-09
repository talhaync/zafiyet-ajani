import sqlite3


def find_books(db_path, author):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    query = "SELECT title, year FROM books WHERE author = '" + author + "' ORDER BY year"
    cur.execute(query)
    rows = cur.fetchall()

    conn.close()
    return rows


if __name__ == "__main__":
    name = input("Author: ")
    for title, year in find_books("library.db", name):
        print(f"{year} - {title}")
