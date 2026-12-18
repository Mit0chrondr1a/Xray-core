package cache

import (
	"container/list"
	"sync"
)

// Lru simple, fast lru cache implementation
type Lru interface {
	Get(key interface{}) (value interface{}, ok bool)
	GetKeyFromValue(value interface{}) (key interface{}, ok bool)
	PeekKeyFromValue(value interface{}) (key interface{}, ok bool) // Peek means check but NOT bring to top
	Put(key, value interface{})
}

type lru struct {
	capacity         int
	doubleLinkedlist *list.List
	keyToElement     map[interface{}]*list.Element
	valueToElement   map[interface{}]*list.Element
	mu               sync.Mutex
}

type lruElement struct {
	key   interface{}
	value interface{}
}

// NewLru initializes a lru cache
func NewLru(cap int) Lru {
	if cap < 0 {
		cap = 0
	}
	initCap := min(cap, 1024)
	return &lru{
		capacity:         cap,
		doubleLinkedlist: list.New(),
		keyToElement:     make(map[interface{}]*list.Element, initCap),
		valueToElement:   make(map[interface{}]*list.Element, initCap),
	}
}

func (l *lru) Get(key interface{}) (value interface{}, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if element, ok := l.keyToElement[key]; ok {
		l.doubleLinkedlist.MoveToFront(element)
		return element.Value.(*lruElement).value, true
	}
	return nil, false
}

func (l *lru) GetKeyFromValue(value interface{}) (key interface{}, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if element, ok := l.valueToElement[value]; ok {
		l.doubleLinkedlist.MoveToFront(element)
		return element.Value.(*lruElement).key, true
	}
	return nil, false
}

func (l *lru) PeekKeyFromValue(value interface{}) (key interface{}, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if element, ok := l.valueToElement[value]; ok {
		return element.Value.(*lruElement).key, true
	}
	return nil, false
}

func (l *lru) Put(key, value interface{}) {
	l.mu.Lock()
	e := &lruElement{key, value}
	if element, ok := l.keyToElement[key]; ok {
		oldValue := element.Value.(*lruElement).value
		element.Value = e
		l.doubleLinkedlist.MoveToFront(element)
		if oldValue != value {
			delete(l.valueToElement, oldValue)
			l.valueToElement[value] = element
		}
	} else {
		element := l.doubleLinkedlist.PushFront(e)
		l.keyToElement[key] = element
		l.valueToElement[value] = element
		if l.doubleLinkedlist.Len() > l.capacity {
			toBeRemove := l.doubleLinkedlist.Back()
			l.doubleLinkedlist.Remove(toBeRemove)
			ev := toBeRemove.Value.(*lruElement)
			delete(l.keyToElement, ev.key)
			delete(l.valueToElement, ev.value)
		}
	}
	l.mu.Unlock()
}
