// Read-only connection check: node test.js
import { NimbusPost } from "./nimbuspost.js";

const np = new NimbusPost();

const couriers = await np.getCouriers();
const list = couriers.items ?? couriers;
console.log(`Couriers: ${list.length}`, list.slice(0, 5).map((c) => c.displayName || c.name));

const warehouses = await np.getWarehouses();
console.log(`Warehouses: ${warehouses.length}`, warehouses.map((w) => w.name));

const orders = await np.getOrders({ page: 1, limit: 5 });
console.log(`Orders (latest ${orders.length}):`);
for (const o of orders) console.log(`  ${o.order_number}  ${o.order_status_label || o.order_status}  ₹${o.total_amount}`);

console.log("\n✅ Connected to NimbusPost");
