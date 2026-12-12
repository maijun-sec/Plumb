export class TsTaskListClean {
  items: string[] = [];

  add(item: string): void {
    this.items.push(item);
  }

  get(index: number): string {
    return this.items[index];
  }
}

export function tsTaskListClean(): void {
  const tasks = new TsTaskListClean();
  tasks.add('a constant headline');
  console.log(tasks.get(0));
}
