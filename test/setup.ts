import { initializeServerContext } from "../src/shared/server-context";

initializeServerContext({
  orgUrl: "https://dev.azure.com/test-org",
  orgName: "test-org",
  isOnPremise: false,
  isPATAuth: false,
});
