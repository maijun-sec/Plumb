export class Report {
  private payload: string = '';

  setPayload(): void {
    this.payload = process.env.NAME as string;
  }

  showReport(): void {
    console.log(this.payload);
  }
}

export function handle(): void {
  const r = new Report();
  r.setPayload();
  r.showReport();
}
