package org.intenthunter.inputs;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

public class InputActivity extends Activity {
    private String key;
    private Bundle other;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Intent intent = getIntent();
        intent.getIntExtra("count", 0);
        intent.getData();
        intent.getExtras().getString("label");
        if (state != null) {
            state.getString("saved");
        }
        other.getString(key);
        String selected;
        switch (intent.getFlags()) {
            case 5:
                selected = "first";
                break;
            case 100:
                selected = "second";
                break;
            default:
                selected = "other";
        }
        intent.getStringExtra(selected);
        try {
            intent.getIntExtra("try", 0);
        } catch (RuntimeException ignored) {
            intent.getStringExtra("catch");
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        intent.getStringExtra("new");
        intent.getBundleExtra("nested").getString("inner");
        intent.getDataString();
    }

    private void unreachable() {
        getIntent().getStringExtra("unreachable");
    }
}
