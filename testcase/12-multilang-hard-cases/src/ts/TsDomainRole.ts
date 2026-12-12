export function handle(n: number): void {
  let idx: number;
  if (n >= 0 && n <= 2) {
    idx = n;
  } else {
    idx = 0;
  }
  const arr = [1, 2, 3];
  console.log(arr[idx]);
}
