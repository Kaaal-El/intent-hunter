package org.intenthunter.lifecycle;

import android.app.Activity;
import android.os.Bundle;

public class ExampleActivity extends BaseActivity {}

class BaseActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        ExampleHelper.record(3);
        ExampleHelper.record("example");
    }
}
