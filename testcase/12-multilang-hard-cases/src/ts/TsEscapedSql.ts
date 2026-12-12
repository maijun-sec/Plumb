export class TsEscaper {
  value: string = '';

  replace(from: string, to: string): string {
    return this.value.replace(from, to);
  }
}

export function tsEscapedSql(db: any): void {
  const escaper = new TsEscaper();
  escaper.value = process.env.NAME as string;
  const escaped = escaper.replace("'", "''");
  db.prepare("SELECT * FROM t WHERE n = '" + escaped + "'");
}
