import os


class PyParamObjectInner:
    def __init__(self):
        self.value = ''


class PyParamObjectOuter:
    def __init__(self):
        self.inner = PyParamObjectInner()


def py_use_param_object_holder(holder):
    holder.inner.value = os.environ.get('HEADLINE', '')
    print(holder.inner.value)


def py_call_with_param_object_holder():
    py_use_param_object_holder(PyParamObjectOuter())
