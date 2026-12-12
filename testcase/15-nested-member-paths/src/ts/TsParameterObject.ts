export class TsParamObjectInner {
  value: string = '';
}

export class TsParamObjectOuter {
  inner: TsParamObjectInner = new TsParamObjectInner();
}

export function tsUseParamObjectHolder(holder: TsParamObjectOuter): void {
  holder.inner.value = process.env.HEADLINE as string;
  console.log(holder.inner.value);
}

export function tsCallWithParamObjectHolder(): void {
  tsUseParamObjectHolder(new TsParamObjectOuter());
}
