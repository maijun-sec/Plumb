export function build(name: string): string {
  return "SELECT * FROM t WHERE n = '" + name + "'";
}

export function handle(): void {
  console.log(build(process.env.NAME as string));
}
