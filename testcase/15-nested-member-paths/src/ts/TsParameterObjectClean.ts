export class TsParamObjectCleanInner {
  value: string = '';
}

export class TsParamObjectCleanOuter {
  inner: TsParamObjectCleanInner = new TsParamObjectCleanInner();
}

export function tsUseParamObjectCleanHolder(holder: TsParamObjectCleanOuter): void {
  holder.inner.value = 'a constant headline';
  console.log(holder.inner.value);
}

export function tsCallWithParamObjectCleanHolder(): void {
  tsUseParamObjectCleanHolder(new TsParamObjectCleanOuter());
}
