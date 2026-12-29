# Supplement the generated src/Makefile without adding test code to production.
VECTOR_OBJS := $(addprefix $(VECTOR_BUILD)/,$(addsuffix .o,$(VECTOR_NAMES)))
.PHONY: btq-compare
btq-compare: $(VECTOR_BUILD)/btq-compare

$(VECTOR_BUILD)/%.o: $(VECTOR_DIR)/%.cpp
	$(CXX) $(DEFS) $(DEFAULT_INCLUDES) $(INCLUDES) $(test_test_btq_CPPFLAGS) \
	  $(test_test_btq_CXXFLAGS) $(CXXFLAGS) -c $< -o $@

$(VECTOR_BUILD)/btq-compare: $(VECTOR_OBJS) test/test_btq$(EXEEXT)
	$(test_test_btq_LINK) $(test_test_btq_OBJECTS) $(VECTOR_OBJS) $(test_test_btq_LDADD) $(LIBS)
