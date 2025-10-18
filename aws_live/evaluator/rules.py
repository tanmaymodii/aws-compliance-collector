"""
Rules Engine - Evaluates compliance rules using JMESPath-like expressions
"""
import json
import re
from datetime import datetime, timezone
from typing import Dict, Any, Optional, Union, List
import logging
from .helpers import EVAL_HELPERS

logger = logging.getLogger(__name__)

class RulesEngine:
    def __init__(self):
        self.functions = {
            'length': self._length,
            'days_ago': self._days_ago,
            'days_from_now': self._days_from_now,
            'now': self._now,
            'contains': self._contains,
            'starts_with': self._starts_with,
            'ends_with': self._ends_with,
            'matches': self._matches,
            'in': self._in,
            'not_in': self._not_in,
            'gt': self._gt,
            'gte': self._gte,
            'lt': self._lt,
            'lte': self._lte,
            'eq': self._eq,
            'ne': self._ne,
            'and': self._and,
            'or': self._or,
            'not': self._not,
            'all': self._all,
            'any': self._any,
            # Add helper functions
            **EVAL_HELPERS
        }
    
    def evaluate(self, expression: str, data: Dict[str, Any]) -> Union[bool, Any]:
        """
        Evaluate a JMESPath-like expression against data
        
        Args:
            expression: The expression to evaluate
            data: The data to evaluate against
            
        Returns:
            The result of the evaluation
        """
        try:
            # Handle simple boolean expressions
            if expression.lower() in ['true', 'false']:
                return expression.lower() == 'true'
            
            # Handle null checks
            if expression == 'null':
                return None
            
            # Handle string literals
            if expression.startswith('"') and expression.endswith('"'):
                return expression[1:-1]
            
            # Handle numeric literals
            if expression.replace('.', '').replace('-', '').isdigit():
                return float(expression) if '.' in expression else int(expression)
            
            # Handle array literals
            if expression.startswith('[') and expression.endswith(']'):
                return self._parse_array(expression)
            
            # Handle function calls first (they can contain operators)
            if '(' in expression and ')' in expression:
                return self._evaluate_function(expression, data)
            
            # Handle operators (but only if not inside function calls)
            if any(op in expression for op in ['==', '!=', '>=', '<=', '>', '<', '&&', '||']):
                return self._evaluate_operator(expression, data)
            
            # Handle property access
            if '.' in expression or '[' in expression:
                return self._evaluate_property_access(expression, data)
            
            # Handle simple variable references
            return self._get_value(expression, data)
            
        except Exception as e:
            logger.error(f"Failed to evaluate expression '{expression}': {e}")
            return False
    
    def _parse_array(self, expression: str) -> List[Any]:
        """Parse array literal like [1, 2, 3]"""
        try:
            # Simple array parsing - this could be enhanced
            content = expression[1:-1].strip()
            if not content:
                return []
            
            items = []
            for item in content.split(','):
                item = item.strip()
                if item.startswith('"') and item.endswith('"'):
                    items.append(item[1:-1])
                elif item.replace('.', '').replace('-', '').isdigit():
                    items.append(float(item) if '.' in item else int(item))
                else:
                    items.append(item)
            return items
        except Exception as e:
            logger.error(f"Failed to parse array '{expression}': {e}")
            return []
    
    def _split_function_args(self, args_str: str) -> List[str]:
        """Split function arguments handling nested parentheses and brackets"""
        try:
            parts = []
            current_part = ""
            paren_count = 0
            bracket_count = 0
            
            for char in args_str:
                if char == '(':
                    paren_count += 1
                elif char == ')':
                    paren_count -= 1
                elif char == '[':
                    bracket_count += 1
                elif char == ']':
                    bracket_count -= 1
                elif char == ',' and paren_count == 0 and bracket_count == 0:
                    parts.append(current_part.strip())
                    current_part = ""
                    continue
                
                current_part += char
            
            if current_part.strip():
                parts.append(current_part.strip())
            
            return parts
        except Exception as e:
            logger.error(f"Failed to split function args '{args_str}': {e}")
            return [args_str]
    
    def _evaluate_function(self, expression: str, data: Dict[str, Any]) -> Any:
        """Evaluate function calls like length(@) or days_ago(@)"""
        try:
            # Extract function name and arguments
            match = re.match(r'(\w+)\((.*)\)', expression)
            if not match:
                return False
            
            func_name = match.group(1)
            args_str = match.group(2)
            
            if func_name not in self.functions:
                logger.error(f"Unknown function: {func_name}. Available functions: {list(self.functions.keys())}")
                return False
            
            # Parse arguments
            args = []
            if args_str.strip():
                # Handle complex expressions in arguments for all/any functions
                if func_name in ['all', 'any'] and ',' in args_str:
                    parts = self._split_function_args(args_str)
                    # First part is the collection, second part is the condition
                    collection_expr = parts[0].strip()
                    condition_expr = parts[1].strip() if len(parts) > 1 else None
                    
                    # Evaluate the collection expression
                    if collection_expr == '@':
                        collection = data
                    elif collection_expr.startswith('"') and collection_expr.endswith('"'):
                        collection = collection_expr[1:-1]
                    elif collection_expr.replace('.', '').replace('-', '').isdigit():
                        collection = float(collection_expr) if '.' in collection_expr else int(collection_expr)
                    else:
                        # Complex expression - evaluate it
                        collection = self.evaluate(collection_expr, data)
                    
                    args.append(collection)
                    if condition_expr:
                        args.append(condition_expr)  # Pass as string, don't pre-evaluate
                else:
                    # Simple argument parsing for other functions
                    for arg in args_str.split(','):
                        arg = arg.strip()
                        if arg == '@':
                            args.append(data)
                        elif arg.startswith('"') and arg.endswith('"'):
                            args.append(arg[1:-1])
                        elif arg.replace('.', '').replace('-', '').isdigit():
                            args.append(float(arg) if '.' in arg else int(arg))
                        else:
                            # Handle property access in arguments
                            if '.' in arg or '[' in arg:
                                args.append(self._evaluate_property_access(arg, data))
                            else:
                                args.append(self._get_value(arg, data))
            
            return self.functions[func_name](*args)
            
        except Exception as e:
            logger.error(f"Failed to evaluate function '{expression}': {e}")
            return False
    
    def _evaluate_property_access(self, expression: str, data: Dict[str, Any]) -> Any:
        """Evaluate property access like data.field or data['field']"""
        try:
            parts = []
            current = ""
            in_brackets = False
            
            for char in expression:
                if char == '[':
                    if current:
                        parts.append(current)
                        current = ""
                    in_brackets = True
                elif char == ']':
                    if current:
                        parts.append(current.strip('"'))
                        current = ""
                    in_brackets = False
                elif char == '.' and not in_brackets:
                    if current:
                        parts.append(current)
                        current = ""
                else:
                    current += char
            
            if current:
                parts.append(current)
            
            result = data
            for i, part in enumerate(parts):
                if part == '@' and i == 0:
                    # @ refers to the root of the data
                    result = data.get('@', data)
                elif isinstance(result, dict):
                    result = result.get(part)
                elif isinstance(result, list) and part.isdigit():
                    result = result[int(part)]
                else:
                    return None
            
            return result
            
        except Exception as e:
            logger.error(f"Failed to evaluate property access '{expression}': {e}")
            return None
    
    def _evaluate_operator(self, expression: str, data: Dict[str, Any]) -> bool:
        """Evaluate operators like ==, !=, >=, etc."""
        try:
            # Handle logical operators first
            if '&&' in expression:
                parts = expression.split('&&')
                return all(self.evaluate(part.strip(), data) for part in parts)
            
            if '||' in expression:
                parts = expression.split('||')
                return any(self.evaluate(part.strip(), data) for part in parts)
            
            # Handle comparison operators - check in order of specificity
            operators = ['>=', '<=', '==', '!=', '>', '<']
            for op in operators:
                if op in expression:
                    left, right = expression.split(op, 1)
                    left_val = self.evaluate(left.strip(), data)
                    right_val = self.evaluate(right.strip(), data)
                    
                    if op == '==':
                        return left_val == right_val
                    elif op == '!=':
                        return left_val != right_val
                    elif op == '>':
                        return left_val > right_val
                    elif op == '>=':
                        return left_val >= right_val
                    elif op == '<':
                        return left_val < right_val
                    elif op == '<=':
                        return left_val <= right_val
            
            return False
            
        except Exception as e:
            logger.error(f"Failed to evaluate operator '{expression}': {e}")
            return False
    
    def _get_value(self, key: str, data: Dict[str, Any]) -> Any:
        """Get value from data by key"""
        if key in data:
            return data[key]
        return None
    
    # Function implementations
    def _length(self, value: Any) -> int:
        """Get length of array or string"""
        if isinstance(value, (list, str)):
            return len(value)
        return 0
    
    def _days_ago(self, date_str: str) -> int:
        """Calculate days ago from date string"""
        try:
            if isinstance(date_str, str):
                # Parse ISO format date
                if 'T' in date_str:
                    dt = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
                else:
                    dt = datetime.fromisoformat(date_str)
                
                now = datetime.now(timezone.utc)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                
                return (now - dt).days
            return 0
        except Exception as e:
            logger.error(f"Failed to calculate days ago for '{date_str}': {e}")
            return 0
    
    def _days_from_now(self, date_str: str) -> int:
        """Calculate days from now to date string"""
        try:
            if isinstance(date_str, str):
                # Parse ISO format date
                if 'T' in date_str:
                    dt = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
                else:
                    dt = datetime.fromisoformat(date_str)
                
                now = datetime.now(timezone.utc)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                
                return (dt - now).days
            return 0
        except Exception as e:
            logger.error(f"Failed to calculate days from now for '{date_str}': {e}")
            return 0
    
    def _now(self) -> str:
        """Get current timestamp in ISO format"""
        return datetime.now(timezone.utc).isoformat()
    
    def _contains(self, container: Any, item: Any) -> bool:
        """Check if container contains item"""
        if isinstance(container, (list, str)):
            return item in container
        return False
    
    def _starts_with(self, string: str, prefix: str) -> bool:
        """Check if string starts with prefix"""
        if isinstance(string, str):
            return string.startswith(prefix)
        return False
    
    def _ends_with(self, string: str, suffix: str) -> bool:
        """Check if string ends with suffix"""
        if isinstance(string, str):
            return string.endswith(suffix)
        return False
    
    def _matches(self, string: str, pattern: str) -> bool:
        """Check if string matches regex pattern"""
        if isinstance(string, str):
            return bool(re.match(pattern, string))
        return False
    
    def _in(self, value: Any, container: Any) -> bool:
        """Check if value is in container"""
        if isinstance(container, (list, tuple)):
            return value in container
        return False
    
    def _not_in(self, value: Any, container: Any) -> bool:
        """Check if value is not in container"""
        if isinstance(container, (list, tuple)):
            return value not in container
        return True
    
    def _gt(self, a: Any, b: Any) -> bool:
        """Greater than"""
        return a > b
    
    def _gte(self, a: Any, b: Any) -> bool:
        """Greater than or equal"""
        return a >= b
    
    def _lt(self, a: Any, b: Any) -> bool:
        """Less than"""
        return a < b
    
    def _lte(self, a: Any, b: Any) -> bool:
        """Less than or equal"""
        return a <= b
    
    def _eq(self, a: Any, b: Any) -> bool:
        """Equal"""
        return a == b
    
    def _ne(self, a: Any, b: Any) -> bool:
        """Not equal"""
        return a != b
    
    def _and(self, *args: Any) -> bool:
        """Logical AND"""
        return all(args)
    
    def _or(self, *args: Any) -> bool:
        """Logical OR"""
        return any(args)
    
    def _not(self, value: Any) -> bool:
        """Logical NOT"""
        return not value
    
    def _all(self, collection: Any, condition: Any = None) -> bool:
        """Check if all items in collection satisfy condition"""
        if not isinstance(collection, (list, tuple)):
            return False
        
        if condition is None:
            return all(bool(item) for item in collection)
        
        # If condition is already evaluated (not a string), just check if it's truthy
        if not isinstance(condition, str):
            return bool(condition)
        
        # Evaluate condition for each item
        try:
            for item in collection:
                # Create a context where @ refers to the item itself
                item_data = {'@': item, 'resource': item}
                if not self.evaluate(condition, item_data):
                    return False
            return True
        except Exception as e:
            logger.warning(f"Failed to evaluate all condition: {e}")
            return False
    
    def _any(self, collection: Any, condition: str = None) -> bool:
        """Check if any items in collection satisfy condition"""
        if not isinstance(collection, (list, tuple)):
            return False
        
        if condition is None:
            return any(bool(item) for item in collection)
        
        # For now, return True if collection is not empty
        # TODO: Implement proper condition evaluation
        return len(collection) > 0

