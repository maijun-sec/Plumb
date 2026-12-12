class Memo {
  constructor() {
    this.caption = '';
  }

  keepCaption(value) {
    this.caption = value;
  }

  showCaption() {
    console.log(this.caption);
  }
}

function publishSame() {
  const only = new Memo();
  only.keepCaption(process.env.HEADLINE);
  only.showCaption();
}
