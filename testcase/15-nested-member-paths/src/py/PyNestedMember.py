import os


class PyDeepInner:
    def __init__(self):
        self.value = ''


class PyDeepOuter:
    def __init__(self):
        self.inner = PyDeepInner()


def py_nested_member():
    holder = PyDeepOuter()
    holder.inner.value = os.environ.get('HEADLINE', '')
    print(holder.inner.value)
