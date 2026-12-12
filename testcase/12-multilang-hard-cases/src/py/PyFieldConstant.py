class Notice:
    def __init__(self):
        self.payload = ''

    def set_payload(self):
        self.payload = 'safe'

    def display_report(self):
        print(self.payload)
