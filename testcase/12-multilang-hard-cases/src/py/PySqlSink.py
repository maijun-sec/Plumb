import os


def handle(cur):
    name = os.environ.get('NAME')
    cur.execute("SELECT * FROM t WHERE n = '" + name + "'")
