class Poster {
  constructor() {
    this.caption = '';
  }

  pinText(value) {
    this.caption = value;
  }

  printText() {
    console.log(this.caption);
  }
}

function publishOther() {
  const first = new Poster();
  const second = new Poster();
  first.pinText(process.env.HEADLINE);
  second.printText();
}
