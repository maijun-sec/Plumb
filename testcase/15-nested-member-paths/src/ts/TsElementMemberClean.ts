export class TsPlainSlotBox {
  value: string = '';
}

export function tsElementMemberClean(): void {
  const boxes: TsPlainSlotBox[] = [];
  boxes.push(new TsPlainSlotBox());
  boxes[0].value = 'a constant headline';
  console.log(boxes[0].value);
}
