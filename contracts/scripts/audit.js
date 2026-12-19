// Auditor-registry actions for the MeasurementRegistry
// contract, driven by environment variables so shell scripts
// can compose them. Run with `npx hardhat run
// scripts/audit.js --network localhost` against a local node,
// with env CONTRACT naming the deployed registry. The owner
// actions are signed by the node's first account (the contract
// owner after deployment); the auditor actions are signed by
// the account at env AUDITOR_INDEX (default 1), the auditor's
// own wallet.
//
// Actions (env ACTION):
//   auditor-address
//             Print ADDR= of the auditor account (the account
//             at AUDITOR_INDEX).
//   add-auditor
//             The owner places the auditor account's address
//             on the active auditor list. Prints ADDED.
//   register-login-key
//             The owner registers the demo public-key login
//             key: env LOGIN_HASH (the SHA-256 hash of the
//             key's own bytes), LOGIN_KEY_TYPE and
//             LOGIN_KEM_TYPES (comma-separated). Prints
//             LOGIN_KEY_SET.
//   set-profile
//             The auditor writes its own profile from env
//             PROFILE_NAME, PROFILE_DESCRIPTION,
//             PROFILE_WEBSITE and PROFILE_CONTACT. Prints
//             PROFILE_SET.
//   file-report
//             The auditor files an audit report from env
//             MEASUREMENT, REPORT_URL and REPORT_HASH.
//             Prints REPORT_FILED.
//   deprecate
//             The owner deprecates the auditor account's
//             address with env REASON. Prints DEPRECATED.
const { ethers } = require("hardhat");

async function main() {
  const action = process.env.ACTION;
  const factory = await ethers.getContractFactory("MeasurementRegistry");
  const contract = factory.attach(process.env.CONTRACT);
  const signers = await ethers.getSigners();
  const auditor = signers[Number(process.env.AUDITOR_INDEX ?? 1)];
  const auditorAddr = await auditor.getAddress();

  if (action === "auditor-address") {
    console.log(`ADDR=${auditorAddr}`);
  } else if (action === "add-auditor") {
    await (await contract.addAuditor(auditorAddr)).wait();
    console.log("ADDED");
  } else if (action === "register-login-key") {
    const kemTypes = process.env.LOGIN_KEM_TYPES.split(",");
    await (
      await contract.setLoginKeys([process.env.LOGIN_HASH], [process.env.LOGIN_KEY_TYPE], [kemTypes])
    ).wait();
    console.log("LOGIN_KEY_SET");
  } else if (action === "set-profile") {
    await (
      await contract
        .connect(auditor)
        .setAuditorProfile(
          process.env.PROFILE_NAME,
          process.env.PROFILE_DESCRIPTION,
          process.env.PROFILE_WEBSITE,
          process.env.PROFILE_CONTACT
        )
    ).wait();
    console.log("PROFILE_SET");
  } else if (action === "file-report") {
    await (
      await contract
        .connect(auditor)
        .addAuditReport(process.env.MEASUREMENT, process.env.REPORT_URL, process.env.REPORT_HASH)
    ).wait();
    console.log("REPORT_FILED");
  } else if (action === "deprecate") {
    await (await contract.deprecateAuditor(auditorAddr, process.env.REASON)).wait();
    console.log("DEPRECATED");
  } else {
    throw new Error(`unknown ACTION ${action}`);
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
