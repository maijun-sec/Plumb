export function handle(db: any, name: string): void {
  db.prepare("SELECT * FROM t WHERE n = '" + name + "'");
}
