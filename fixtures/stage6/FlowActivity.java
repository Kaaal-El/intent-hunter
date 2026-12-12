package org.intenthunter.flow;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;

public class FlowActivity extends Activity {
    private String remembered;
    private String other;

    public FlowActivity() {
        Helpers.construction();
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Intent intent = getIntent();
        String label = intent.getStringExtra("label");
        String forwarded = Helpers.relay(7L, label);
        String unrelated = Helpers.relay(8L, "independent");
        Helpers.unrelated(unrelated);
        Helpers.usesSecond(label, label);
        boolean flag = intent.getBooleanExtra("flag", false);
        if (flag) {
            Helpers.inBranch(forwarded);
        }
        ValueHandler handler = state == null ? new FirstHandler() : new SecondHandler();
        handler.receive(forwarded);
        remember(forwarded);
        consumeRemembered();
        other = "different field";
        Helpers.unrelated(other);
        Helpers.storeStatic(forwarded);
        Helpers.consumeStatic();
        Helpers.normalized(forwarded.trim());
        Helpers.recursive(Helpers.relayRecursively(forwarded, 2));
        Helpers.wideArguments(1, 2, 3, 4, 5, forwarded);
        Helpers.opaque(forwarded);

        Uri uri = intent.getData();
        Helpers.path(uri.getQueryParameter("name"));
        long amount = intent.getLongExtra("amount", 0L);
        Helpers.number(amount + 1L);
        String[] tags = intent.getStringArrayExtra("tags");
        Helpers.tag(tags[0]);
        RuntimeException exception = (RuntimeException) intent.getSerializableExtra("exception");
        try {
            throw exception;
        } catch (RuntimeException caught) {
            Helpers.caught(caught);
        }
        Helpers.wrapped(new WrappedIntent(intent).getStringExtra("wrapped"));
    }

    private void remember(String value) {
        remembered = value;
    }

    private void consumeRemembered() {
        Log.i("instance", remembered);
    }

    @Override
    protected void onStart() {
        super.onStart();
        Log.i("start", currentIntent().getStringExtra("start"));
    }

    private Intent currentIntent() {
        return getIntent();
    }

    @Override
    protected void onResume() {
        super.onResume();
        Log.i("resume field", remembered);
        Log.i("resume intent", getIntent().getStringExtra("resume"));
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        Helpers.inspect(intent);
        Helpers.inspect(new Intent());
        if (intent.getBooleanExtra("replace", false)) {
            setIntent(intent);
        }
    }

    @Override
    protected void onRestoreInstanceState(Bundle state) {
        super.onRestoreInstanceState(state);
        Helpers.restored(state.getString("saved"));
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        Helpers.result(data.getStringExtra("result"));
    }

    private void unreachable(Intent intent) {
        Helpers.unrelated(intent.getStringExtra("unreachable"));
    }
}

class OtherActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        Helpers.consumeStatic();
    }
}

interface ValueHandler {
    void receive(String value);
}

class WrappedIntent extends Intent {
    WrappedIntent(Intent original) {
        super(original);
    }
}

class FirstHandler implements ValueHandler {
    @Override
    public void receive(String value) {
        Log.i("first", value);
    }
}

class SecondHandler implements ValueHandler {
    @Override
    public void receive(String value) {
        Log.i("second", value);
    }
}

class Helpers {
    private static String shared;

    static String relay(long independent, String value) {
        return identity(value);
    }

    static String identity(String value) {
        return value;
    }

    static String relayRecursively(String value, int remaining) {
        return remaining == 0 ? value : relayRecursively(value, remaining - 1);
    }

    static void construction() {}
    static void unrelated(String value) {}
    static void inBranch(String value) { Log.i("branch", value); }
    static void normalized(String value) { Log.i("normalized", value); }
    static void recursive(String value) { Log.i("recursive", value); }
    static void wideArguments(int a, int b, int c, int d, int e, String value) { Log.i("wide", value); }
    static void usesSecond(String ignored, String value) { Log.i("second", value); }
    static void inspect(Intent intent) { Log.i("inspect", intent.getStringExtra("delivered")); }
    static void wrapped(String value) {}
    static void path(String value) { Log.i("path", value); }
    static void number(long value) { Log.i("number", String.valueOf(value)); }
    static void tag(String value) { Log.i("tag", value); }
    static void caught(RuntimeException value) { Log.i("caught", "expected", value); }
    static void restored(String value) {}
    static void result(String value) {}
    static native void opaque(String value);

    static void storeStatic(String value) {
        shared = value;
    }

    static void consumeStatic() {
        Log.i("static", shared);
    }
}
