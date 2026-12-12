export class TsTaskList {
  items: string[] = [];

  add(item: string): void {
    this.items.push(item);
  }

  get(index: number): string {
    return this.items[index];
  }
}

export function tsTaskList(): void {
  const tasks = new TsTaskList();
  tasks.add(process.env.HEADLINE as string);
  console.log(tasks.get(0));
}
