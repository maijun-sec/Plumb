export class SingleBoard {
  private title: string = '';

  keepTitle(value: string): void {
    this.title = value;
  }

  showTitle(): void {
    console.log(this.title);
  }
}

export function publishSame(): void {
  const only = new SingleBoard();
  only.keepTitle(process.env.HEADLINE as string);
  only.showTitle();
}
