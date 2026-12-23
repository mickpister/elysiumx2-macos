export * from "./server.js";
export * from "./client.js";

if (require.main === module) {
  console.log("Start the reference relay from tests or by importing startRelay().");
}
