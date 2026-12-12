export class NoticeBoard {
  private headline: string = '';

  saveHeadline(value: string): void {
    this.headline = value;
  }

  printHeadline(): void {
    console.log(this.headline);
  }
}

export function publishOther(): void {
  const first = new NoticeBoard();
  const second = new NoticeBoard();
  first.saveHeadline(process.env.HEADLINE as string);
  second.printHeadline();
}
