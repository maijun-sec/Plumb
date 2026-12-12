export function tsMapEntry(): void {
  const entries = new Map<string, string>();
  entries.set('headline', process.env.HEADLINE as string);
  console.log(entries.get('headline'));
}
