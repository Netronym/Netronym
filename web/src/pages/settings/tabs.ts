/** The tab to show: the wanted one when the user can see it, else the first they can. */
export function visibleTab(visible: string[], wanted: string | null | undefined): string {
  return wanted && visible.includes(wanted) ? wanted : (visible[0] ?? "");
}
