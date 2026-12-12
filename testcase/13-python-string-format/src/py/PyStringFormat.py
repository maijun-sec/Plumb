import os


def handle():
    name = os.environ.get('NAME')
    message = 'user: %s' % name
    print(message)
