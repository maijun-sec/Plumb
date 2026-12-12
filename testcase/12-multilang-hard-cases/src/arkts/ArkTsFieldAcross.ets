export class ArkTsReport {
  private payload: string = '';

  setPayload(): void {
    this.payload = process.env.NAME as string;
  }

  showReport(): void {
    console.log(this.payload);
  }
}

export function arkTsHandle(): void {
  const r = new ArkTsReport();
  r.setPayload();
  r.showReport();
}
