package compobj

import (
	"fmt"
	"io"

	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/ast"
	"github.com/yuin/gopher-lua/parse"
)

// compile loads a chunk as Lua does, its multiple assignments made safe
// first: gopher-lua (v1.1.1 to its master of 2026-04) compiles the value of
// a local target of a multiple assignment straight into the register of the
// local, so a later value reading it reads the new one, and
//
//	a, b = b, a
//
// leaves both a and b holding the former b. Lua evaluates all the values
// before assigning any: each multiple assignment is compiled as
//
//	do local t1, t2 = b, a; a, b = t1, t2 end
//
// whose values are fresh locals no target is.
func compile(L *lua.LState, r io.Reader, name string) (*lua.LFunction, error) {
	chunk, err := parse.Parse(r, name)
	if err != nil {
		return nil, err
	}
	chunk = safeStmts(chunk, new(int))
	proto, err := lua.Compile(chunk, name)
	if err != nil {
		return nil, err
	}
	return L.NewFunctionFromProto(proto), nil
}

// safeStmts returns the statements with their multiple assignments made
// safe, those of the blocks and functions they hold too. n numbers the
// temporary locals.
func safeStmts(stmts []ast.Stmt, n *int) []ast.Stmt {
	out := make([]ast.Stmt, len(stmts))
	for i, s := range stmts {
		out[i] = safeStmt(s, n)
	}
	return out
}

func safeStmt(s ast.Stmt, n *int) ast.Stmt {
	switch s := s.(type) {
	case *ast.AssignStmt:
		safeExprs(s.Lhs, n)
		safeExprs(s.Rhs, n)
		if len(s.Lhs) < 2 {
			return s
		}
		names := make([]string, len(s.Lhs))
		temps := make([]ast.Expr, len(s.Lhs))
		for i := range s.Lhs {
			*n++
			// not a Lua name: no chunk can name it
			names[i] = fmt.Sprintf("(assign %d)", *n)
			id := &ast.IdentExpr{Value: names[i]}
			id.SetLine(s.Line())
			id.SetLastLine(s.LastLine())
			temps[i] = id
		}
		local := &ast.LocalAssignStmt{Names: names, Exprs: s.Rhs}
		local.SetLine(s.Line())
		local.SetLastLine(s.LastLine())
		assign := &ast.AssignStmt{Lhs: s.Lhs, Rhs: temps}
		assign.SetLine(s.Line())
		assign.SetLastLine(s.LastLine())
		block := &ast.DoBlockStmt{Stmts: []ast.Stmt{local, assign}}
		block.SetLine(s.Line())
		block.SetLastLine(s.LastLine())
		return block
	case *ast.LocalAssignStmt:
		safeExprs(s.Exprs, n)
	case *ast.FuncCallStmt:
		safeExpr(s.Expr, n)
	case *ast.DoBlockStmt:
		s.Stmts = safeStmts(s.Stmts, n)
	case *ast.WhileStmt:
		safeExpr(s.Condition, n)
		s.Stmts = safeStmts(s.Stmts, n)
	case *ast.RepeatStmt:
		safeExpr(s.Condition, n)
		s.Stmts = safeStmts(s.Stmts, n)
	case *ast.IfStmt:
		safeExpr(s.Condition, n)
		s.Then = safeStmts(s.Then, n)
		s.Else = safeStmts(s.Else, n)
	case *ast.NumberForStmt:
		safeExpr(s.Init, n)
		safeExpr(s.Limit, n)
		safeExpr(s.Step, n)
		s.Stmts = safeStmts(s.Stmts, n)
	case *ast.GenericForStmt:
		safeExprs(s.Exprs, n)
		s.Stmts = safeStmts(s.Stmts, n)
	case *ast.FuncDefStmt:
		safeExpr(s.Func, n)
	case *ast.ReturnStmt:
		safeExprs(s.Exprs, n)
	}
	return s
}

func safeExprs(l []ast.Expr, n *int) {
	for _, e := range l {
		safeExpr(e, n)
	}
}

// safeExpr makes safe the functions an expression holds.
func safeExpr(e ast.Expr, n *int) {
	switch e := e.(type) {
	case *ast.FunctionExpr:
		e.Stmts = safeStmts(e.Stmts, n)
	case *ast.AttrGetExpr:
		safeExpr(e.Object, n)
		safeExpr(e.Key, n)
	case *ast.TableExpr:
		for _, f := range e.Fields {
			safeExpr(f.Key, n)
			safeExpr(f.Value, n)
		}
	case *ast.FuncCallExpr:
		safeExpr(e.Func, n)
		safeExpr(e.Receiver, n)
		safeExprs(e.Args, n)
	case *ast.LogicalOpExpr:
		safeExpr(e.Lhs, n)
		safeExpr(e.Rhs, n)
	case *ast.RelationalOpExpr:
		safeExpr(e.Lhs, n)
		safeExpr(e.Rhs, n)
	case *ast.StringConcatOpExpr:
		safeExpr(e.Lhs, n)
		safeExpr(e.Rhs, n)
	case *ast.ArithmeticOpExpr:
		safeExpr(e.Lhs, n)
		safeExpr(e.Rhs, n)
	case *ast.UnaryMinusOpExpr:
		safeExpr(e.Expr, n)
	case *ast.UnaryNotOpExpr:
		safeExpr(e.Expr, n)
	case *ast.UnaryLenOpExpr:
		safeExpr(e.Expr, n)
	}
}
