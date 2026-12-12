import os


def build(name):
    return "SELECT * FROM t WHERE n = '" + name + "'"


def handle():
    print(build(os.environ.get('NAME')))
