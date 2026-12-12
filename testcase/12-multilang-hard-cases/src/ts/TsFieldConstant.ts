export class Notice {
  private payload: string = '';

  setPayload(): void {
    this.payload = 'safe';
  }

  showReport(): void {
    console.log(this.payload);
  }
}
