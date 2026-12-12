import os


class PyTainted:
    def __init__(self):
        self.payload = ''

    def py_store_value(self):
        self.payload = os.environ.get('NAME')


class PyUntouched:
    def __init__(self):
        self.payload = ''

    def py_show_value(self):
        print(self.payload)
