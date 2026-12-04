package filter

import (
	"fmt"
	"regexp"

	"github.com/bgpfix/bgpfix/meta"
)

func (e *Expr) tagParse() error {
	// check operator (TRUE/EQ/LIKE), make value string or regexp
	switch e.Op {
	case OP_PRESENT:
		// non-empty tag or tags
	case OP_EQ:
		if _, ok := e.Val.(string); !ok {
			e.Val = fmt.Sprintf("%v", e.Val)
		}
	case OP_LIKE: // value is a string
		re, err := regexp.Compile(e.Val.(string))
		if err != nil {
			return fmt.Errorf("invalid regex: %w", err)
		}
		e.Val = re
	default:
		return ErrOp
	}

	// make index either nil or a valid tag key
	if e.Idx != nil {
		key := fmt.Sprintf("%v", e.Idx)
		if !meta.ValidKey(key) {
			return fmt.Errorf("invalid tag key %s, need [A-Za-z0-9_.:/-]", key)
		}
		e.Idx = key
	}

	e.Types = true
	return nil
}

func (e *Expr) tagEval(ev *Eval) Res {
	tags := &ev.Msg.Tags

	// check_val checks specific tag value
	check_val := func(val string) bool {
		switch e.Op {
		case OP_PRESENT:
			return val != ""
		case OP_EQ:
			return val == e.Val
		case OP_LIKE:
			return e.Val.(*regexp.Regexp).MatchString(val)
		default:
			panic("unreachable")
		}
	}

	// specific tag key?
	if e.Idx != nil {
		val := tags.Get(e.Idx.(string))
		if val == "" {
			return RES_ABSENT
		}
		return resBool(check_val(val))
	}

	// look for any tag match
	res := RES_ABSENT
	tags.Each(func(_, val string) {
		if res != RES_TRUE {
			res = resBool(check_val(val))
		}
	})
	return res
}
