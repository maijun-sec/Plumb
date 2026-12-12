import os


def py_map_entry():
    entries = {}
    entries['headline'] = os.environ.get('HEADLINE', '')
    print(entries['headline'])
