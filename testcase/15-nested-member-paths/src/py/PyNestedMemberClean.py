import os


class PyFlatInner:
    def __init__(self):
        self.value = ''


class PyFlatOuter:
    def __init__(self):
        self.inner = PyFlatInner()


def py_nested_member_clean():
    holder = PyFlatOuter()
    holder.inner.value = 'a constant headline'
    print(holder.inner.value)
