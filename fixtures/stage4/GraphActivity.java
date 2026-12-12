package org.intenthunter.graph;

import android.app.Activity;
import android.os.Bundle;

public class GraphActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Step step = state == null ? new First() : new Second();
        step.run();
        First first = state == null ? new First() : new OverrideFirst();
        first.virtualCall();
        Shared.nativeCall();
    }
}

class OtherActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        Shared.visit();
        Shared.load();
    }
}

interface Step {
    default void run() {
        Shared.cycle();
    }
}

class First implements Step {
    void virtualCall() {
        Shared.visit();
    }
}

class Second implements Step {
    @Override
    public void run() {
        Shared.visit();
    }
}

class OverrideFirst extends First {
    @Override
    void virtualCall() {
        super.virtualCall();
    }
}

class Shared {
    static void cycle() {
        cycle();
    }

    static void visit() {}

    static void load() {
        try {
            Class.forName("example.Optional").getDeclaredMethod("visit").invoke(null);
        } catch (ReflectiveOperationException ignored) {
        }
    }

    static native void nativeCall();

    static void unreachable() {}
}
