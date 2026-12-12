export class TsTainted {
  private payload: string = '';

  tsStoreValue(): void {
    this.payload = process.env.NAME as string;
  }
}

export class TsUntouched {
  private payload: string = '';

  tsShowValue(): void {
    console.log(this.payload);
  }
}
