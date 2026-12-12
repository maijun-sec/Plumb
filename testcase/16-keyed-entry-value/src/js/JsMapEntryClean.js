function jsMapEntryClean() {
  const entries = new Map();
  entries.set('headline', 'a constant headline');
  console.log(entries.get('headline'));
}
