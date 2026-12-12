export class TsFlatInner {
  value: string = '';
}

export class TsFlatOuter {
  inner: TsFlatInner = new TsFlatInner();
}

export function tsNestedMemberClean(): void {
  const holder = new TsFlatOuter();
  holder.inner.value = 'a constant headline';
  console.log(holder.inner.value);
}
