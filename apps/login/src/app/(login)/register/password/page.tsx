import { redirect } from "next/navigation";

/**
 * AZDIGI: upstream asks for the password here and stores it with the new account. The address is verified first now
 * and the password is set after that (/password/set), so an old link or a page left open starts the registration over.
 */
export default async function Page(props: { searchParams: Promise<Record<string | number | symbol, string | undefined>> }) {
  const { firstname, lastname, email, organization, requestId } = await props.searchParams;
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries({ firstname, lastname, email, organization, requestId })) {
    if (value) params.set(name, value);
  }
  redirect(`/register?${params}`);
}
