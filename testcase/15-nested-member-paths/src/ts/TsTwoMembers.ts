export class TsTwoMembersInner {
  value: string = '';
}

export class TsTwoMembersHolder {
  first: TsTwoMembersInner = new TsTwoMembersInner();
  second: TsTwoMembersInner = new TsTwoMembersInner();
}

export function tsTwoMembers(): void {
  const holder = new TsTwoMembersHolder();
  holder.first.value = process.env.HEADLINE as string;
  console.log(holder.second.value);
}
