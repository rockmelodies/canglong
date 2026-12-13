package reason

import "testing"

func TestParseRefuteDropsAttackText(t *testing.T) {
	ok, reason, err := parseRefute(`{"refuted":true,"reason":"参数是 strconv.Itoa 的结果，不是外部字符串"}`)
	if err != nil || !ok || reason == "" {
		t.Fatalf("ok=%v reason=%q err=%v", ok, reason, err)
	}
	if _, _, err := parseRefute(`{"refuted":true,"reason":"send a payload"}`); err == nil {
		t.Fatal("含攻击文本的反证被保留")
	}
	ok, _, err = parseRefute(`{"refuted":false,"reason":"还不能排除外部输入"}`)
	if err != nil || ok {
		t.Fatalf("未反证时应保持原裁决 ok=%v err=%v", ok, err)
	}
}
