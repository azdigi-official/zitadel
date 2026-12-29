import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { VerifyForm } from "./verify-form";

let query = "";
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => "/verify",
  useSearchParams: () => new URLSearchParams(query),
}));

vi.mock("next-intl", () => ({
  useTranslations: () => (key: string) => key,
}));

vi.mock("@/lib/actions/verify", () => ({
  sendVerification: vi.fn(),
  resendVerification: vi.fn(),
}));

describe("VerifyForm", () => {
  let mockSendVerification: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    vi.clearAllMocks();

    const { sendVerification } = await import("@/lib/actions/verify");
    mockSendVerification = vi.mocked(sendVerification);
    mockSendVerification.mockResolvedValue({ redirect: "/success" });
  });

  afterEach(() => {
    cleanup();
    query = "";
  });

  test("the choice in the link is sent with the code and with a request for a new mail (AZDIGI)", async () => {
    query = "setup=passkey";
    const { resendVerification } = await import("@/lib/actions/verify");
    vi.mocked(resendVerification).mockResolvedValue({} as never);
    render(<VerifyForm userId="user-1" code="123456" isInvite={false} submit={true} />);
    await waitFor(() => expect(mockSendVerification).toHaveBeenCalledWith(expect.objectContaining({ setup: "passkey" })));

    fireEvent.click(await screen.findByTestId("resend-button"));
    await waitFor(() => expect(resendVerification).toHaveBeenCalledWith(expect.objectContaining({ setup: "passkey" })));
  });

  describe("Input Focus", () => {
    test("should autofocus the code input on mount", () => {
      const { getByTestId } = render(<VerifyForm userId="user-1" code="" isInvite={false} submit={false} />);
      expect(getByTestId("code-text-input")).toHaveFocus();
    });
  });

  describe("Auto-submit Behavior", () => {
    test("should call sendVerification automatically when submit=true", async () => {
      render(<VerifyForm userId="user-1" code="123456" isInvite={false} submit={true} />);

      await waitFor(() => {
        expect(mockSendVerification).toHaveBeenCalledWith(
          expect.objectContaining({
            code: "123456",
            userId: "user-1",
          }),
        );
      });
    });

    test("should prefill code but not auto-submit when submit=false", () => {
      render(<VerifyForm userId="user-1" code="123456" isInvite={false} submit={false} />);

      const input = screen.getByTestId("code-text-input");
      expect(input).toHaveValue("123456");

      const submitButton = screen.getByTestId("submit-button");
      expect(submitButton).toBeInTheDocument();

      expect(mockSendVerification).not.toHaveBeenCalled();
    });
  });
});
