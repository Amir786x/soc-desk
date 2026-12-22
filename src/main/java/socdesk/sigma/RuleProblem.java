package socdesk.sigma;

/** Says, in words the rule's author can act on, why a rule cannot be used. */
public class RuleProblem extends Exception {
    public RuleProblem(String message) {
        super(message);
    }
}
