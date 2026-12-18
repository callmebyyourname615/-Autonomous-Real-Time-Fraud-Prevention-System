// Compare the database experiment with the existing domain, without exposing a case API.
const { readFileSync } = require("node:fs");
const { SyntheticCases, CaseError } = require("../../apps/fraud-api/dist/cases.js");
const input = JSON.parse(readFileSync(0, "utf8"));
const cases = new SyntheticCases(input.evidence, () => input.now);
const results = input.steps.map(step => {
  const actor = input.actors[step.actor];
  try {
    let value;
    switch (step.method) {
      case "create": value = cases.create(actor, step.id, step.ids); break;
      case "get": value = cases.get(actor, step.id); break;
      case "list": value = cases.list(actor); break;
      case "change": value = cases.change(actor, step.id, step.revision, step.command, step.reason); break;
      case "link": value = cases.link(actor, step.id, step.revision, step.ids, step.reason); break;
      default: throw new Error("Unsupported fixture operation");
    }
    for (const item of Array.isArray(value) ? value : [value]) {
      for (const event of item.history) delete event.at;
    }
    return { value };
  } catch (error) {
    if (!(error instanceof CaseError)) throw error;
    return { error: error.code };
  }
});
process.stdout.write(JSON.stringify(results));
