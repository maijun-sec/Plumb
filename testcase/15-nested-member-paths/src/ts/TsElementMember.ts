export class TsSlotBox {
  value: string = '';
}

export function tsElementMember(): void {
  const boxes: TsSlotBox[] = [];
  boxes.push(new TsSlotBox());
  boxes[0].value = process.env.HEADLINE as string;
  console.log(boxes[0].value);
}
