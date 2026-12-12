function jsMapEntry() {
  const entries = new Map();
  entries.set('headline', process.env.HEADLINE);
  console.log(entries.get('headline'));
}
