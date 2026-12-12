class PyParamObjectCleanInner:
    def __init__(self):
        self.value = ''


class PyParamObjectCleanOuter:
    def __init__(self):
        self.inner = PyParamObjectCleanInner()


def py_use_param_object_clean_holder(holder):
    holder.inner.value = 'a constant headline'
    print(holder.inner.value)


def py_call_with_param_object_clean_holder():
    py_use_param_object_clean_holder(PyParamObjectCleanOuter())
