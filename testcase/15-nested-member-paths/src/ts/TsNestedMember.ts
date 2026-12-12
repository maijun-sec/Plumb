export class TsDeepInner {
  value: string = '';
}

export class TsDeepOuter {
  inner: TsDeepInner = new TsDeepInner();
}

export function tsNestedMember(): void {
  const holder = new TsDeepOuter();
  holder.inner.value = process.env.HEADLINE as string;
  console.log(holder.inner.value);
}
