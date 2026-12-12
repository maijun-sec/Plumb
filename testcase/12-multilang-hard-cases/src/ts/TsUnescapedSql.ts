export class TsEscaperPlain {
  value: string = '';

  replace(from: string, to: string): string {
    return this.value.replace(from, to);
  }
}

export function tsUnescapedSql(db: any): void {
  const escaper = new TsEscaperPlain();
  escaper.value = process.env.NAME as string;
  const raw = escaper.replace(';', '');
  db.prepare("SELECT * FROM t WHERE n = '" + raw + "'");
}
