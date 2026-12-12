export function tsMapEntryClean(): void {
  const entries = new Map<string, string>();
  entries.set('headline', 'a constant headline');
  console.log(entries.get('headline'));
}
