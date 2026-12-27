package dev.vocschool.catalog;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class CourseInputTest {
    private final UUID category=UUID.randomUUID();
    @Test void trimsAndRecognizesMeaningfulDescription(){
        var input=new CourseInput("  Wiring basics "," Practice safely ",category,CourseInput.Difficulty.FOUNDATION,20,0);
        assertEquals("Wiring basics",input.title());assertTrue(CourseInput.hasDescription(input.description()));
    }
    @Test void emptyDescriptionIsDraftOnly(){
        assertFalse(CourseInput.hasDescription(new CourseInput("Course"," ",category,CourseInput.Difficulty.ADVANCED,2,0).description()));
    }
    @Test void refusesNegativePriceAndEmptyTitle(){
        assertThrows(IllegalArgumentException.class,()->new CourseInput("x","y",category,CourseInput.Difficulty.FOUNDATION,10,-1));
        assertThrows(IllegalArgumentException.class,()->new CourseInput(" ","y",category,CourseInput.Difficulty.FOUNDATION,10,0));
    }
}
