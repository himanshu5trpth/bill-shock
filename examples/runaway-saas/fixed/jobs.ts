import axios from "axios";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

export async function hydrateInvoices(orderIds: string[]) {
  const recentOrders = await prisma.order.findMany({
    take: 100,
    select: { id: true, total: true },
  });
  const accounts = await prisma.account.findMany({
    where: { id: { in: orderIds } },
    take: 100,
    select: { id: true, plan: true },
  });
  const fxBulk = await axios.post("https://fx.internal/rates/bulk", { ids: orderIds });
  const accountById = new Map(accounts.map((a) => [a.id, a]));
  return {
    total: recentOrders.length,
    hydrated: orderIds.map((id) => ({
      id,
      account: accountById.get(id),
      fx: fxBulk.data[id],
    })),
  };
}
