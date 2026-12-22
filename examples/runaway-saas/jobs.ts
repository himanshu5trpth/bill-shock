import axios from "axios";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

export async function hydrateInvoices(orderIds: string[]) {
  const allOrders = await prisma.order.findMany();
  const hydrated = await Promise.all(
    orderIds.map(async (id) => {
      const account = await prisma.account.findUnique({ where: { id } });
      const fx = await axios.get(`https://fx.internal/rate?order=${id}`);
      return { id, account, fx: fx.data };
    }),
  );
  return { total: allOrders.length, hydrated };
}
