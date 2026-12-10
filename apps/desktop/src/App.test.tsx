import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { installMockBackend } from "./mocks/backend";
import { App } from "./App";

function setup(query: string) {
  installMockBackend(new URLSearchParams(query));
  return render(<App />);
}

afterEach(() => {
  cleanup();
  clearMocks();
});

describe("App", () => {
  it("shows the disconnected state with no fabricated statistics", async () => {
    setup("scenario=disconnected&lang=ko");
    expect(await screen.findByTestId("status")).toHaveTextContent("연결 안 됨");
    expect(screen.getByText("지연 시간").nextSibling).toHaveTextContent("—");
    expect(screen.getByText("트래픽").nextSibling).toHaveTextContent("—");
  });

  it("shows measured statistics when connected", async () => {
    setup("scenario=connected&lang=en");
    expect(await screen.findByTestId("status")).toHaveTextContent("Connected");
    expect(screen.getByText("Latency").nextSibling).toHaveTextContent("38 ms");
    expect(screen.getByText("Traffic").nextSibling).toHaveTextContent("24.8 MB");
    expect(screen.getByTestId("elapsed").textContent).toMatch(/^01:24:0\d$/);
  });

  it("signs in with id/password only, with no second-factor selector", async () => {
    setup("scenario=first-launch&lang=en");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Install" }));
    const power = await screen.findByRole("button", { name: "Connect" });
    await waitFor(() => expect(power).toBeEnabled());
    await user.click(power);
    const dialog = await screen.findByTestId("auth-dialog");
    const connect = within(dialog).getByRole("button", { name: "Connect" });
    expect(connect).toBeDisabled();
    // The `auth` method field is submitted automatically; no choice is shown.
    expect(within(dialog).queryByRole("radio", { name: "Email code" })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("radio", { name: "Authenticator app" })).not.toBeInTheDocument();
    await user.type(within(dialog).getByLabelText("HEMOS ID"), "hemos");
    await user.type(within(dialog).getByLabelText("Password"), "pw");
    expect(connect).toBeEnabled();
    expect(within(dialog).getByRole("checkbox", { name: "Remember password" })).not.toBeChecked();
  });

  it("explains a missing network service on the main screen", async () => {
    setup("scenario=service-missing&lang=en");
    expect(await screen.findByText("The network service is not installed.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Connect" })).toBeDisabled();
  });
});
