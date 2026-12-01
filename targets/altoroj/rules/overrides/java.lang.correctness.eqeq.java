class Bar {
    void main() {
        boolean myBoolean;

        // ruleid:eqeq
        if (myBoolean == myBoolean) {
            return;
        }

        // ruleid:eqeq
        if (myBoolean != myBoolean) {
            return;
        }

        float someFloat;
        // ruleid:eqeq
        if (someFloat != someFloat) {
            return;
        }

        String error = null;
        // ok:eqeq
        if (error != null) {
            return;
        }

        String other = null;
        // ok:eqeq
        if (other == null) {
            return;
        }
    }
}
