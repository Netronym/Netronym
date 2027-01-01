import { expect, test } from "@playwright/test";
import { login } from "./helpers";

test("cluster: join errors, create, see the node and catalog, delete", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Cluster" }).click();
  await expect(page.getByRole("heading", { name: "Cluster", exact: true })).toBeVisible();
  const main = page.getByRole("main");

  // Joining a primary that does not answer says so.
  await main.getByRole("tab", { name: "Join a cluster" }).click();
  await main.getByRole("textbox", { name: /^Primary's web service URL/ }).fill("https://127.0.0.1:9/");
  await main.getByRole("textbox", { name: /^Administrator on the primary/ }).fill("admin");
  await main.getByLabel(/^Password/).fill("whatever password");
  await main.getByRole("textbox", { name: /^Web service URL/ }).fill("https://ns2.nodes.internal:8453/");
  const joinAddresses = main.getByRole("combobox", { name: /^Addresses/ });
  await joinAddresses.fill("192.0.2.2");
  await joinAddresses.press("Enter");
  await main.getByRole("button", { name: "Join cluster" }).click();
  await expect(page.getByText(/cannot connect to 127.0.0.1/)).toBeVisible();
  await main.getByRole("tab", { name: "Create a cluster" }).click();

  await main.getByRole("textbox", { name: /^Cluster domain/ }).fill("nodes.internal");
  await main.getByRole("textbox", { name: "Node name" }).fill("ns1");
  await expect(main.getByText("This node will be ns1.nodes.internal")).toBeVisible();
  // Plain HTTP is refused with the reason.
  await main.getByRole("textbox", { name: /^Web service URL/ }).fill("http://ns1.nodes.internal:8053/");
  const addresses = main.getByRole("combobox", { name: /^Addresses/ });
  await addresses.fill("192.0.2.1");
  await addresses.press("Enter");
  await main.getByRole("button", { name: "Create cluster" }).click();
  await expect(page.getByText(/is not an HTTPS URL/)).toBeVisible();

  await main.getByRole("textbox", { name: /^Web service URL/ }).fill("https://ns1.nodes.internal:8453/");
  await main.getByRole("button", { name: "Create cluster" }).click();
  await expect(main.getByRole("cell", { name: /^ns1\.nodes\.internal this node/ })).toBeVisible();
  await expect(main.getByRole("cell", { name: "192.0.2.1" })).toBeVisible();
  await expect(main.getByRole("link", { name: "cluster-catalog.nodes.internal." })).toBeVisible();

  await expect(main.getByRole("button", { name: "Remove" })).toHaveCount(0);

  // The dashboard's node select also covers the alerts and the system card.
  await page.getByRole("link", { name: "Dashboard" }).click();
  // The node list was cached as empty before the cluster existed.
  await page.reload();
  await page.getByRole("combobox", { name: "Node" }).click();
  await page.getByRole("option", { name: "Whole cluster" }).click();
  await expect(page.getByTestId("system-this-node")).toBeVisible();
  await expect(page.getByTestId("version-line")).toBeVisible();
  await page.getByRole("link", { name: "Cluster" }).click();

  // The catalog and cluster zones are listed with the zones.
  await main.getByRole("link", { name: "cluster-catalog.nodes.internal." }).click();
  await expect(page.getByRole("heading", { name: "cluster-catalog.nodes.internal." })).toBeVisible();
  await page.getByRole("link", { name: "Cluster" }).click();

  await main.getByRole("button", { name: "Delete cluster" }).click();
  await page.getByRole("dialog", { name: "Delete the cluster?" }).getByRole("button", { name: "Delete" }).click();
  await expect(main.getByRole("button", { name: "Create cluster" })).toBeVisible();
});
